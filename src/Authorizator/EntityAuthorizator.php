<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator;

use Flexsyscz\FileSystem\Directories\AppDirectory;
use Flexsyscz\FileSystem\Directories\TempDirectory;
use Flexsyscz\Security\User\LoggedUser;
use Nextras\Orm\Entity\IEntity;


/**
 * Authorizes an entity by its method onAuthorize(LoggedUser): bool, see AuthorizableEntity.
 * An entity without the method is always allowed.
 */
final class EntityAuthorizator
{
	/**
	 * The directories are not used anymore, they are kept for backward compatibility of the constructor.
	 */
	public function __construct(
		AppDirectory $appDirectory,
		TempDirectory $tempDirectory,
		private LoggedUser $loggedUser,
	) {
	}


	public function authorize(IEntity $entity): bool
	{
		if ($entity instanceof AuthorizableEntity) {
			return $entity->onAuthorize($this->loggedUser);
		}

		if (method_exists($entity, 'onAuthorize')) {
			return $entity->onAuthorize($this->loggedUser) === true;
		}

		return true;
	}
}
