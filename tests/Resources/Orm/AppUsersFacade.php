<?php declare(strict_types=1);

namespace Tests\Resources\Orm;

use Flexsyscz\Model\Users\UsersFacade;
use Flexsyscz\Model\Values;
use Nextras\Orm\Entity\IEntity;
use Nextras\Orm\Repository\IRepository;


/**
 * @extends UsersFacade<AppUser>
 */
final class AppUsersFacade extends UsersFacade
{
	public int $repositoryCalls = 0;


	public function getRepository(): IRepository
	{
		$this->repositoryCalls++;
		return parent::getRepository();
	}


	public function create(Values $values): IEntity
	{
		throw new \LogicException('Not used in tests.');
	}


	public function update(IEntity $entity, Values $values): void
	{
		throw new \LogicException('Not used in tests.');
	}


	public function delete(IEntity $entity): void
	{
		throw new \LogicException('Not used in tests.');
	}
}
