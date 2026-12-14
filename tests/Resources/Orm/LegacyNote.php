<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Flexsyscz\Security\User\LoggedUser;
use Nextras\Orm\Entity\Entity;


/**
 * Entity authorized by the method onAuthorize() without the interface (supported for backward compatibility).
 * @property int $id {primary}
 */
final class LegacyNote extends Entity
{
	public mixed $result = null;


	public function onAuthorize(LoggedUser $user): mixed
	{
		return $this->result;
	}
}
